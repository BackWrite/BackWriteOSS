// SPDX-License-Identifier: Apache-2.0

use crate::state::{
    self, logout_account, navigate, spawn_refresh, submit_login, submit_register, submit_setup,
    StudioState,
};
use crate::ui::{scope_bar, status_pill};
use crate::{
    api,
    icons::{
        action_icon, icon_svg, AUTH_EYE_HIDE_SVG, AUTH_EYE_SHOW_SVG, AUTH_USER_ICON_SVG,
        BACKWRITE_LOGO_SVG, LOGIN_ICON_SVG, SIGNUP_ICON_SVG, WINDOW_CLOSE_SVG, WINDOW_MAXIMIZE_SVG,
        WINDOW_MINIMIZE_SVG,
    },
    pages, NavItem, Page, NAV_GROUPS, NAV_ITEMS,
};
use dioxus::prelude::*;

fn nav_group(
    title: &str,
    group_pages: &[Page],
    query: &str,
    active: Signal<Page>,
    sidebar_open: Signal<bool>,
) -> Element {
    let needle = query.trim().to_lowercase();
    let filtered: Vec<Page> = group_pages
        .iter()
        .copied()
        .filter(|page| {
            if needle.is_empty() {
                return true;
            }
            let meta = page.meta();
            let haystack = format!("{} {} {}", meta.label, meta.summary, meta.slug).to_lowercase();
            haystack.contains(&needle)
        })
        .collect();
    if filtered.is_empty() {
        return rsx! {};
    }
    let current = active();
    rsx! {
        div { class: "nav-group",
            div { class: "nav-group-title", "{title}" }
            div { class: "nav-list",
                for page in filtered.into_iter() {
                    {nav_button(page, current == page, active, sidebar_open)}
                }
            }
        }
    }
}

fn nav_button(
    page: Page,
    is_active: bool,
    active: Signal<Page>,
    mut sidebar_open: Signal<bool>,
) -> Element {
    let meta = page.meta();
    let icon_markup = icon_svg(page);
    let class = if is_active {
        "nav-btn nav-btn-active"
    } else {
        "nav-btn"
    };
    let badge = if meta.badge.is_empty() {
        None
    } else {
        Some(meta.badge)
    };
    rsx! {
        button {
            class: "{class}",
            onclick: move |_| {
                navigate(active, page);
                if api::viewport_is_narrow() {
                    sidebar_open.set(false);
                }
            },
            span { class: "nav-icon", dangerous_inner_html: "{icon_markup}" }
            span { class: "nav-label", "{meta.label}" }
            if let Some(label) = badge {
                span { class: "nav-badge", "{label}" }
            }
        }
    }
}

fn palette_item(item: NavItem, active: Signal<Page>, mut palette_open: Signal<bool>) -> Element {
    let page = item.page;
    let icon_markup = icon_svg(page);
    let route = format!("{}{}", api::proxy_prefix(), page.path());
    rsx! {
        button {
            class: "palette-item",
            onclick: move |_| {
                navigate(active, page);
                palette_open.set(false);
            },
            span { class: "nav-icon", dangerous_inner_html: "{icon_markup}" }
            span { class: "palette-item-main",
                span { class: "palette-item-name", "{item.label}" }
                span { class: "palette-item-summary", "{item.summary}" }
            }
            span { class: "palette-item-route mono", "{route}" }
        }
    }
}

fn desktop_window_action(action: &str) {
    let script = format!("if (window.bwDesktopControl) {{ window.bwDesktopControl('{action}'); }}");
    let _ = web_sys::js_sys::eval(&script);
}

fn resize_handles() -> Element {
    let edges = ["n", "s", "e", "w", "ne", "nw", "se", "sw"];
    rsx! {
        for edge in edges {
            div {
                class: "bw-resize-handle bw-resize-{edge}",
                "data-bw-resize": "{edge}",
                "aria-hidden": "true",
            }
        }
    }
}

fn window_controls() -> Element {
    rsx! {
        div { class: "window-controls", role: "group", "aria-label": "Window controls", "data-no-drag": "true",
            button {
                id: "app-minimize",
                r#type: "button",
                class: "window-control",
                title: "Minimize window",
                "aria-label": "Minimize window",
                onclick: move |_| desktop_window_action("minimize"),
                span { class: "bw-icon bw-icon-16", dangerous_inner_html: "{WINDOW_MINIMIZE_SVG}" }
            }
            button {
                id: "app-maximize",
                r#type: "button",
                class: "window-control",
                title: "Maximize window",
                "aria-label": "Maximize window",
                onclick: move |_| desktop_window_action("maximize"),
                span { class: "bw-icon bw-icon-16", dangerous_inner_html: "{WINDOW_MAXIMIZE_SVG}" }
            }
            button {
                id: "app-close",
                r#type: "button",
                class: "window-control window-control-close",
                title: "Close window",
                "aria-label": "Close window",
                onclick: move |_| desktop_window_action("close"),
                span { class: "bw-icon bw-icon-16", dangerous_inner_html: "{WINDOW_CLOSE_SVG}" }
            }
        }
    }
}

fn valid_local_username(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 3
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && value.chars().all(|ch| {
            ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '.' | '_' | '-')
        })
}

fn password_strength(password: &str) -> (u8, &'static str, &'static str) {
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
    match score.min(4) {
        0 | 1 => (score.min(4), "Weak", "weak"),
        2 => (2, "Fair", "fair"),
        3 => (3, "Good", "good"),
        _ => (4, "Strong", "strong"),
    }
}

#[component]
fn AuthGate(studio: Signal<StudioState>) -> Element {
    let state = studio.read().clone();
    let setup_mode = state.setup_required;
    let mut registering = use_signal(|| false);
    let register_mode = !setup_mode && registering();
    let mut username = use_signal(String::new);
    let mut display_name = use_signal(String::new);
    let mut email = use_signal(String::new);
    let mut password = use_signal(String::new);
    let mut confirm_password = use_signal(String::new);
    let mut device_name = use_signal(String::new);
    let mut show_password = use_signal(|| false);
    let mut advanced_open = use_signal(|| false);
    let mut form_error = use_signal(String::new);
    let busy = state.auth_busy;
    let heading = if setup_mode {
        "Set up your owner account"
    } else if register_mode {
        "Create your local account"
    } else {
        "Sign in to Backwrite"
    };
    let subtitle = if setup_mode {
        "Choose a username and password for this Backwrite control plane. You can add local accounts and approved devices later."
    } else if register_mode {
        "Choose a username and password. This account joins the local Backwrite Studio as a member."
    } else {
        "Use your local username and password to open your database control plane."
    };
    let mode_pill = if setup_mode {
        "OWNER SETUP"
    } else if register_mode {
        "LOCAL ACCOUNT"
    } else {
        "SIGN IN"
    };
    let password_autocomplete = if setup_mode || register_mode {
        "new-password"
    } else {
        "current-password"
    };
    let pass_value = password();
    let pass_len = pass_value.chars().count();
    let (strength, strength_label, strength_tone) = password_strength(&pass_value);
    let bar1 = if strength >= 1 {
        format!("auth-strength-bar {strength_tone}")
    } else {
        "auth-strength-bar".to_string()
    };
    let bar2 = if strength >= 2 {
        format!("auth-strength-bar {strength_tone}")
    } else {
        "auth-strength-bar".to_string()
    };
    let bar3 = if strength >= 3 {
        format!("auth-strength-bar {strength_tone}")
    } else {
        "auth-strength-bar".to_string()
    };
    let bar4 = if strength >= 4 {
        format!("auth-strength-bar {strength_tone}")
    } else {
        "auth-strength-bar".to_string()
    };
    let has_lower = pass_value.chars().any(|ch| ch.is_ascii_lowercase());
    let has_upper = pass_value.chars().any(|ch| ch.is_ascii_uppercase());
    let has_digit = pass_value.chars().any(|ch| ch.is_ascii_digit());
    let has_symbol = pass_value.chars().any(|ch| !ch.is_ascii_alphanumeric());
    let check_len_class = if pass_len >= 10 {
        "auth-check ok"
    } else {
        "auth-check"
    };
    let check_case_class = if has_lower && has_upper {
        "auth-check ok"
    } else {
        "auth-check"
    };
    let check_digit_class = if has_digit {
        "auth-check ok"
    } else {
        "auth-check"
    };
    let check_symbol_class = if has_symbol {
        "auth-check ok"
    } else {
        "auth-check"
    };
    let confirm_value = confirm_password();
    let mismatch =
        (setup_mode || register_mode) && !confirm_value.is_empty() && confirm_value != pass_value;
    let message = state.auth_message.clone();
    let error_text = form_error();
    let logo_markup = BACKWRITE_LOGO_SVG;
    let password_input_type = if show_password() { "text" } else { "password" };
    let show_password_label = if show_password() { "Hide" } else { "Show" };
    let submit_label = if busy {
        if setup_mode || register_mode {
            "Creating account..."
        } else {
            "Signing in..."
        }
    } else if setup_mode {
        "Create owner account"
    } else if register_mode {
        "Create account"
    } else {
        "Sign in"
    };
    let engines = [
        ("postgres", "PostgreSQL"),
        ("mysql", "MySQL"),
        ("mariadb", "MariaDB"),
        ("sqlite", "SQLite"),
        ("duckdb", "DuckDB"),
        ("clickhouse", "ClickHouse"),
        ("mongodb", "MongoDB"),
        ("valkey", "Valkey"),
    ];
    let submit = move |_| {
        if busy {
            return;
        }
        form_error.set(String::new());
        studio.write().auth_message.clear();
        let name = username().trim().to_ascii_lowercase();
        let pass = password();
        if setup_mode || register_mode {
            if !valid_local_username(&name) {
                form_error.set(
                    "Use 3-64 lowercase letters, numbers, dot, underscore or hyphen. Start with a letter or number."
                        .to_string(),
                );
                return;
            }
            if pass.chars().count() < 10 {
                form_error.set("Password must have at least 10 characters.".to_string());
                return;
            }
            if pass != confirm_password() {
                form_error.set("The two passwords do not match.".to_string());
                return;
            }
            if setup_mode {
                submit_setup(
                    studio,
                    name,
                    display_name().trim().to_string(),
                    email().trim().to_string(),
                    pass,
                );
            } else {
                submit_register(studio, name, display_name().trim().to_string(), pass);
            }
        } else {
            if name.is_empty() {
                form_error.set("Enter your username.".to_string());
                return;
            }
            if pass.is_empty() {
                form_error.set("Enter your password.".to_string());
                return;
            }
            submit_login(studio, name, pass, device_name().trim().to_string());
        }
    };
    rsx! {
        div { class: "auth-page",
            {resize_handles()}
            div { class: "desktop-window-bar", "data-window-drag": "true",
                div { class: "desktop-window-title",
                    span { class: "brand-mark small", dangerous_inner_html: "{logo_markup}" }
                    span { "Backwrite Studio" }
                }
                {window_controls()}
            }
            div { class: "auth-shell-v2",
                aside { class: "auth-brand-panel",
                    div { class: "auth-brand-row",
                        span { class: "brand-mark", dangerous_inner_html: "{logo_markup}" }
                        div {
                            div { class: "auth-brand-name", "Backwrite" }
                            div { class: "auth-brand-sub mono", "OSS Studio Access" }
                        }
                    }
                    div { class: "auth-eyebrow", "BACKWRITE STUDIO" }
                    h1 { class: "auth-brand-title", "One control plane for your databases and agents." }
                    p { class: "auth-brand-copy",
                        "Branch production-like data, review changes, create snapshots, and give your team or AI agents safe access without leaving your machine."
                    }
                    ul { class: "auth-feature-list",
                        li {
                            span { class: "auth-feature-dot" }
                            div {
                                strong { "Instant database branches" }
                                span { "Fork data in seconds, test schema and queries safely, and merge only what you approve." }
                            }
                        }
                        li {
                            span { class: "auth-feature-dot" }
                            div {
                                strong { "Agent-safe SQL gateway" }
                                span { "Run team and agent queries through policy checks, read-only limits, and destructive-query guards." }
                            }
                        }
                        li {
                            span { class: "auth-feature-dot" }
                            div {
                                strong { "Snapshots, audit and recovery" }
                                span { "Capture point-in-time snapshots, review every change, and roll back when you need to." }
                            }
                        }
                    }
                    div { class: "auth-engines",
                        div { class: "auth-engines-title", "SUPPORTED ENGINES" }
                        div { class: "auth-engines-grid",
                            for (engine, label) in engines {
                                if let Some(src) = crate::engine_logos::engine_logo_data_uri(engine) {
                                    div { class: "auth-engine",
                                        span { class: "auth-engine-logo", img { src: "{src}", alt: "{label}", aria_hidden: "true" } }
                                        span { class: "auth-engine-name", "{label}" }
                                    }
                                }
                            }
                        }
                    }
                    div { class: "auth-trust-row",
                        span { class: "auth-trust-tag", "Open source" }
                        span { class: "auth-trust-tag", "Local-first" }
                        span { class: "auth-trust-tag", "Your data stays on your machine" }
                    }
                    div { class: "auth-panel-foot mono", "backwrite-local · OSS studio" }
                }
                section { class: "auth-form-panel",
                    div { class: "auth-card-v2",
                        div { class: "auth-card-top",
                            div {
                                div { class: "auth-card-title", "Backwrite Studio" }
                                div { class: "auth-card-sub", "Database control plane" }
                            }
                            span { class: "auth-mode-pill", "{mode_pill}" }
                        }
                        h2 { class: "auth-heading", "{heading}" }
                        p { class: "auth-subtitle", "{subtitle}" }
                        if !message.is_empty() {
                            div { class: "alert alert-info auth-alert", "{message}" }
                        }
                        if !error_text.is_empty() {
                            div { class: "alert alert-error auth-alert", "{error_text}" }
                        }
                        if !setup_mode {
                            div { class: "auth-tabs", role: "tablist",
                                button {
                                    r#type: "button",
                                    role: "tab",
                                    class: if !register_mode { "auth-tab active" } else { "auth-tab" },
                                    "aria-selected": (!register_mode).to_string(),
                                    onclick: move |_| {
                                        form_error.set(String::new());
                                        studio.write().auth_message.clear();
                                        registering.set(false);
                                    },
                                    span { class: "auth-tab-icon", dangerous_inner_html: "{LOGIN_ICON_SVG}" }
                                    "Sign in"
                                }
                                button {
                                    r#type: "button",
                                    role: "tab",
                                    class: if register_mode { "auth-tab active" } else { "auth-tab" },
                                    "aria-selected": register_mode.to_string(),
                                    onclick: move |_| {
                                        form_error.set(String::new());
                                        studio.write().auth_message.clear();
                                        registering.set(true);
                                    },
                                    span { class: "auth-tab-icon", dangerous_inner_html: "{SIGNUP_ICON_SVG}" }
                                    "Sign up"
                                }
                            }
                        }
                        div { class: "auth-form-fields",
                            div { class: "field auth-field",
                                label { r#for: "accountUsername", "Username" }
                                div { class: "auth-input-wrap",
                                    span { class: "auth-input-icon", dangerous_inner_html: "{AUTH_USER_ICON_SVG}" }
                                    input {
                                        id: "accountUsername",
                                        class: "input auth-input auth-input-with-icon",
                                        autocomplete: "username",
                                        placeholder: "your-username",
                                        value: "{username}",
                                        oninput: move |event| {
                                            form_error.set(String::new());
                                            username.set(event.value());
                                        }
                                    }
                                }
                                if setup_mode || register_mode {
                                    div { class: "auth-hint", "3-64 characters: lowercase letters, numbers, dot, underscore or hyphen." }
                                }
                            }
                            div { class: "field auth-field",
                                label { r#for: "accountPassword", "Password" }
                                div { class: "auth-input-wrap",
                                    input {
                                        id: "accountPassword",
                                        class: "input auth-input auth-input-password",
                                        r#type: "{password_input_type}",
                                        autocomplete: "{password_autocomplete}",
                                        placeholder: "At least 10 characters",
                                        value: "{password}",
                                        oninput: move |event| {
                                            form_error.set(String::new());
                                            password.set(event.value());
                                        }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "auth-reveal",
                                        title: "{show_password_label}",
                                        "aria-label": "{show_password_label}",
                                        onclick: move |_| show_password.set(!show_password()),
                                        span {
                                            class: "auth-reveal-icon",
                                            dangerous_inner_html: if show_password() { AUTH_EYE_HIDE_SVG } else { AUTH_EYE_SHOW_SVG }
                                        }
                                    }
                                }
                            }
                            if setup_mode || register_mode {
                                div { class: "auth-strength",
                                    div { class: "auth-strength-head",
                                        span { "Password strength" }
                                        span { class: "auth-strength-label {strength_tone}", "{strength_label}" }
                                    }
                                    div { class: "auth-strength-bars",
                                        div { class: "{bar1}" }
                                        div { class: "{bar2}" }
                                        div { class: "{bar3}" }
                                        div { class: "{bar4}" }
                                    }
                                    div { class: "auth-checklist",
                                        span { class: "{check_len_class}", "10+ characters" }
                                        span { class: "{check_case_class}", "Upper and lower case" }
                                        span { class: "{check_digit_class}", "A number" }
                                        span { class: "{check_symbol_class}", "A symbol" }
                                    }
                                }
                                div { class: "field auth-field",
                                    label { r#for: "accountPasswordConfirm", "Confirm password" }
                                    div { class: "auth-input-wrap",
                                        input {
                                            id: "accountPasswordConfirm",
                                            class: "input auth-input auth-input-password",
                                            r#type: "{password_input_type}",
                                            autocomplete: "new-password",
                                            placeholder: "Repeat the password",
                                            value: "{confirm_password}",
                                            oninput: move |event| {
                                                form_error.set(String::new());
                                                confirm_password.set(event.value());
                                            }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "auth-reveal",
                                            title: "{show_password_label}",
                                            "aria-label": "{show_password_label}",
                                            onclick: move |_| show_password.set(!show_password()),
                                            span {
                                                class: "auth-reveal-icon",
                                                dangerous_inner_html: if show_password() { AUTH_EYE_HIDE_SVG } else { AUTH_EYE_SHOW_SVG }
                                            }
                                        }
                                    }
                                    if mismatch {
                                        div { class: "auth-hint auth-hint-error", "Passwords do not match." }
                                    }
                                }
                            }
                            button {
                                r#type: "button",
                                class: "auth-advanced-toggle",
                                "aria-expanded": advanced_open().to_string(),
                                onclick: move |_| advanced_open.set(!advanced_open()),
                                if advanced_open() { "Hide advanced options" } else { "Show advanced options" }
                            }
                            if advanced_open() {
                                div { class: "auth-advanced-panel",
                                    if setup_mode || register_mode {
                                        div { class: "field auth-field",
                                            label { r#for: "displayName", "Display name (optional)" }
                                            input {
                                                id: "displayName",
                                                class: "input auth-input",
                                                placeholder: "Your name",
                                                autocomplete: "name",
                                                value: "{display_name}",
                                                oninput: move |event| display_name.set(event.value())
                                            }
                                        }
                                    }
                                    if setup_mode {
                                        div { class: "field auth-field",
                                            label { r#for: "accountEmail", "Email (optional)" }
                                            input {
                                                id: "accountEmail",
                                                class: "input auth-input",
                                                r#type: "email",
                                                placeholder: "owner@example.com",
                                                autocomplete: "email",
                                                value: "{email}",
                                                oninput: move |event| email.set(event.value())
                                            }
                                            div { class: "auth-hint", "Optional contact email. Login still uses your username." }
                                        }
                                    }
                                    if !setup_mode && !register_mode {
                                        div { class: "field auth-field",
                                            label { r#for: "deviceName", "Device label (optional)" }
                                            input {
                                                id: "deviceName",
                                                class: "input auth-input",
                                                placeholder: "Work laptop",
                                                value: "{device_name}",
                                                oninput: move |event| device_name.set(event.value())
                                            }
                                            div { class: "auth-hint", "Shown in Account & Devices so you can revoke this browser later." }
                                        }
                                    }
                                }
                            }
                            button {
                                r#type: "button",
                                class: "btn btn-primary auth-submit",
                                disabled: busy,
                                onclick: submit,
                                span {
                                    class: "auth-btn-icon",
                                    dangerous_inner_html: if setup_mode || register_mode { SIGNUP_ICON_SVG } else { LOGIN_ICON_SVG }
                                }
                                span { "{submit_label}" }
                            }
                            if !setup_mode {
                                if register_mode {
                                    button {
                                        r#type: "button",
                                        class: "btn btn-secondary auth-secondary",
                                        disabled: busy,
                                        onclick: move |_| {
                                            form_error.set(String::new());
                                            studio.write().auth_message.clear();
                                            registering.set(false);
                                        },
                                        span { class: "auth-btn-icon", dangerous_inner_html: "{LOGIN_ICON_SVG}" }
                                        span { "Sign in" }
                                    }
                                } else {
                                    button {
                                        r#type: "button",
                                        class: "btn btn-secondary auth-secondary",
                                        disabled: busy,
                                        onclick: move |_| {
                                            form_error.set(String::new());
                                            studio.write().auth_message.clear();
                                            registering.set(true);
                                        },
                                        span { class: "auth-btn-icon", dangerous_inner_html: "{SIGNUP_ICON_SVG}" }
                                        span { "Sign up" }
                                    }
                                }
                            }
                        }
                        div { class: "auth-footnote",
                            "Your session uses an HttpOnly cookie and CSRF protection. Passwords are stored as Argon2id hashes."
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub fn App() -> Element {
    let studio = use_signal(StudioState::new);
    let active = use_signal(|| Page::from_path(&api::browser_path()));
    let mut sidebar_open = use_signal(|| !api::viewport_is_narrow());
    let mut nav_search = use_signal(String::new);
    let mut palette_open = use_signal(|| false);
    let mut palette_query = use_signal(String::new);
    let mut last_page = use_signal(|| active());

    use_future(move || async move {
        state::refresh_all(studio, String::new()).await;
    });
    let mut onboarding_routed = use_signal(|| false);
    use_effect(move || {
        let authenticated = studio.read().authenticated;
        if authenticated && !onboarding_routed() && api::onboarding_pending() {
            onboarding_routed.set(true);
            navigate(active, Page::Onboarding);
        }
    });
    use_effect(move || {
        let current_page = active();
        if *last_page.peek() == current_page {
            return;
        }
        last_page.set(current_page);
        let should_refresh = {
            let st = studio.peek();
            st.auth_ready && st.authenticated && !st.loading
        };
        if should_refresh {
            spawn_refresh(studio);
        }
    });

    let state_snapshot = studio.read().clone();
    if !state_snapshot.auth_ready {
        return rsx! {
            div { class: "app-root connecting-shell",
                {resize_handles()}
                div { class: "desktop-window-bar", "data-window-drag": "true",
                    div { class: "desktop-window-title",
                        span { class: "brand-mark small", dangerous_inner_html: "{BACKWRITE_LOGO_SVG}" }
                        span { "Backwrite Studio" }
                    }
                    {window_controls()}
                }
                div { style: "flex:1 1 auto;display:flex;align-items:center;justify-content:center;font-family:sans-serif;",
                    "Connecting to Backwrite daemon..."
                }
            }
        };
    }
    if !state_snapshot.authenticated {
        return rsx! { AuthGate { studio } };
    }
    let current = active();
    let logo_markup = BACKWRITE_LOGO_SVG;
    let menu_icon = action_icon("menu-hamburger");
    let search_icon = action_icon("search");
    let refresh_icon = action_icon("refresh");
    let key_icon = action_icon("padlock");
    let close_icon = action_icon("cross");
    let search_value = nav_search.read().clone();
    let current_search = search_value.clone();
    let sidebar_class = if sidebar_open() {
        "sidebar"
    } else {
        "sidebar sidebar-hidden"
    };
    let health_class = if state_snapshot.health_ok {
        "status-chip status-chip-ok"
    } else {
        "status-chip status-chip-bad"
    };
    let account_label = if !state_snapshot.account_username.is_empty() {
        state_snapshot.account_username.clone()
    } else if !state_snapshot.account_email.is_empty() {
        state_snapshot.account_email.clone()
    } else {
        "Account".to_string()
    };
    let refresh_label = if state_snapshot.loading {
        "Refreshing..."
    } else {
        "Refresh"
    };
    let palette_needle = palette_query.read().trim().to_lowercase();
    let palette_items: Vec<NavItem> = NAV_ITEMS
        .iter()
        .copied()
        .filter(|item| {
            if palette_needle.is_empty() {
                return true;
            }
            let haystack = format!("{} {} {}", item.label, item.summary, item.slug).to_lowercase();
            haystack.contains(&palette_needle)
        })
        .collect();

    rsx! {
        div { class: "app-root",
            {resize_handles()}
            header { class: "topbar", "data-window-drag": "true",
                div { class: "topbar-inner",
                    div { class: "topbar-left",
                        button {
                            class: "icon-btn",
                            title: "Toggle sidebar",
                            onclick: move |_| sidebar_open.toggle(),
                            span { class: "bw-icon bw-icon-16", dangerous_inner_html: "{menu_icon}" }
                        }
                        button {
                            class: "brand-link",
                            onclick: move |_| navigate(active, Page::Overview),
                            span { class: "brand-mark", dangerous_inner_html: "{logo_markup}" }
                            span { class: "brand-name", "Backwrite" }
                        }
                        span { class: "topbar-divider" }
                        button {
                            class: "ctx-pill",
                            onclick: move |_| navigate(active, Page::Overview),
                            span { class: "ctx-strong", "backwrite-local" }
                            span { class: "ctx-tag", "OSS" }
                        }
                        span { class: "ctx-muted mono", "instance {state_snapshot.instance}" }
                    }
                    div { class: "topbar-center",
                        button {
                            class: "search-trigger",
                            onclick: move |_| palette_open.set(true),
                            span { class: "search-trigger-left",
                                span { class: "bw-icon bw-icon-14", dangerous_inner_html: "{search_icon}" }
                                span { "Jump to tool or route..." }
                            }
                            kbd { "Ctrl K" }
                        }
                    }
                    div { class: "topbar-right",
                        button {
                            class: "{health_class}",
                            onclick: move |_| navigate(active, Page::Controls),
                            span { class: "status-dot" }
                            "{state_snapshot.health_text}"
                        }
                        button {
                            class: "btn btn-secondary btn-sm",
                            title: "Account & devices",
                            onclick: move |_| navigate(active, Page::Access),
                            span { class: "bw-icon bw-icon-14", dangerous_inner_html: "{key_icon}" }
                            span { "{account_label}" }
                        }
                        button {
                            class: "btn btn-secondary btn-sm",
                            title: "Refresh data",
                            onclick: move |_| spawn_refresh(studio),
                            span { class: "bw-icon bw-icon-14", dangerous_inner_html: "{refresh_icon}" }
                            span { "{refresh_label}" }
                        }
                        {window_controls()}
                    }
                }
            }

            div { class: "shell-body",
                button {
                    r#type: "button",
                    class: if sidebar_open() && api::viewport_is_narrow() { "sidebar-scrim sidebar-scrim-open" } else { "sidebar-scrim" },
                    aria_label: "Close navigation",
                    onclick: move |_| sidebar_open.set(false),
                }
                aside { class: "{sidebar_class}",
                    div { class: "sidebar-head",
                        div { class: "sidebar-workspace",
                            div { class: "sidebar-brand",
                                span { class: "brand-mark small", dangerous_inner_html: "{logo_markup}" }
                                div {
                                    div { class: "sidebar-brand-name", "backwrite-local" }
                                    div { class: "sidebar-brand-sub mono", "localhost · OSS console" }
                                }
                            }
                            span { class: "ctx-tag", "OSS" }
                        }
                        div { class: "sidebar-version mono", "v{state_snapshot.version}" }
                        div { class: "sidebar-search",
                            input {
                                class: "input input-sm",
                                placeholder: "Search studio tools...",
                                value: "{current_search}",
                                oninput: move |event| nav_search.set(event.value())
                            }
                        }
                    }
                    nav { class: "sidebar-nav",
                        for (title, group_pages) in NAV_GROUPS.iter() {
                            {nav_group(title, group_pages, &search_value, active, sidebar_open)}
                        }
                    }
                    div { class: "sidebar-foot",
                        div { class: "daemon-row",
                            div { class: "daemon-avatar", "BW" }
                            div { class: "daemon-meta",
                                div { class: "daemon-name", "bw-daemon" }
                                div { class: "daemon-sub mono", "{state_snapshot.health_text}" }
                            }
                            {status_pill(if state_snapshot.health_ok { "LIVE" } else { "OFF" }, if state_snapshot.health_ok { "green" } else { "red" })}
                        }
                        div { class: "sidebar-foot-actions",
                            div { class: "muted mono", style: "font-size:11px;", "{account_label}" }
                            button {
                                class: "btn-link danger-text",
                                onclick: move |_| logout_account(studio),
                                "Sign out"
                            }
                        }
                    }
                }

                main { class: "main-canvas",
                    if !matches!(current, Page::Access) {
                        {scope_bar(studio)}
                    }
                    {pages::render(current, studio, active)}
                }
            }

            if palette_open() {
                div { class: "modal-backdrop palette-backdrop",
                    div { class: "modal palette-modal",
                        div { class: "modal-head",
                            div { class: "palette-search-row",
                                span { class: "muted", "Search" }
                                input {
                                    class: "palette-input",
                                    placeholder: "Type a tool name, route, or backend...",
                                    value: "{palette_query}",
                                    oninput: move |event| palette_query.set(event.value())
                                }
                            }
                            button {
                                class: "icon-btn",
                                onclick: move |_| palette_open.set(false),
                                span { class: "bw-icon bw-icon-14", dangerous_inner_html: "{close_icon}" }
                            }
                        }
                        div { class: "palette-list",
                            if palette_items.is_empty() {
                                div { class: "empty-state",
                                    div { class: "empty-title", "No matching routes" }
                                    div { class: "empty-detail", "Try another tool name or clear the search." }
                                }
                            } else {
                                for item in palette_items.iter() {
                                    {palette_item(*item, active, palette_open)}
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
