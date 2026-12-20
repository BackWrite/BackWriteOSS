// SPDX-License-Identifier: Apache-2.0

//! SQL editor with schema-aware language completion (SQL LSP), keyboard
//! shortcuts, formatting and cursor-preserving completion insertion.

use crate::sql_lsp::{self, SqlCompletion};
use crate::state::{set_active_sql, StudioState};
use crate::ui::icon_markup;
use dioxus::prelude::*;
use wasm_bindgen::JsCast;

fn active_textarea() -> Option<web_sys::HtmlTextAreaElement> {
    let document = web_sys::window()?.document()?;
    document
        .active_element()?
        .dyn_into::<web_sys::HtmlTextAreaElement>()
        .ok()
}

fn sync_editor_scroll() {
    let Some(element) = active_textarea() else {
        return;
    };
    let Some(document) = web_sys::window().and_then(|window| window.document()) else {
        return;
    };
    let top = element.scroll_top();
    let left = element.scroll_left();
    for id in ["sql-editor-highlight", "sql-editor-gutter"] {
        if let Some(node) = document.get_element_by_id(id) {
            if let Ok(html) = node.dyn_into::<web_sys::HtmlElement>() {
                let _ = html.set_scroll_top(top);
                let _ = html.set_scroll_left(left);
            }
        }
    }
}

fn utf16_to_byte(text: &str, offset: usize) -> usize {
    let mut units = 0usize;
    for (index, ch) in text.char_indices() {
        if units >= offset {
            return index;
        }
        units += ch.len_utf16();
    }
    text.len()
}

fn byte_to_utf16(text: &str, byte: usize) -> usize {
    let mut safe = byte.min(text.len());
    while safe > 0 && !text.is_char_boundary(safe) {
        safe -= 1;
    }
    text[..safe].encode_utf16().count()
}

fn textarea_cursor(value: &str) -> usize {
    active_textarea()
        .and_then(|element| element.selection_start().ok().flatten())
        .map(|offset| utf16_to_byte(value, offset as usize))
        .unwrap_or(value.len())
}

fn apply_completion(
    studio: Signal<StudioState>,
    mut open: Signal<bool>,
    mut pending_cursor: Signal<Option<usize>>,
    mut cursor: Signal<usize>,
    suggestion: &SqlCompletion,
) {
    let current = studio.read().sql_input.clone();
    let cursor_byte = cursor().min(current.len());
    let start = sql_lsp::word_start(&current, cursor_byte);
    let mut insert = suggestion.insert.clone();
    let mut caret = start + insert.len();
    if insert.ends_with('(') {
        insert.push(')');
        caret = start + insert.len() - 1;
    }
    let mut next = String::with_capacity(current.len() + insert.len());
    next.push_str(&current[..start]);
    next.push_str(&insert);
    next.push_str(&current[cursor_byte..]);
    set_active_sql(studio, next.clone());
    cursor.set(caret);
    pending_cursor.set(Some(byte_to_utf16(&next, caret)));
    open.set(false);
}

#[component]
pub fn SqlEditorPane(
    studio: Signal<StudioState>,
    on_execute: EventHandler<()>,
    on_save: EventHandler<()>,
) -> Element {
    let state = studio.read().clone();
    let sql = state.sql_input.clone();
    let schema = state.schema.clone();
    let mut open = use_signal(|| false);
    let mut explicit = use_signal(|| false);
    let mut selected = use_signal(|| 0usize);
    let mut cursor = use_signal(|| sql.len());
    let mut pending_cursor = use_signal(|| None::<usize>);

    use_effect(move || {
        if let Some(position) = pending_cursor() {
            if let Some(element) = active_textarea() {
                let _ = element.focus();
                let _ = element.set_selection_range(position as u32, position as u32);
            }
            pending_cursor.set(None);
        }
    });

    let suggestions: Vec<SqlCompletion> = if open() {
        sql_lsp::completions(&sql, cursor(), &schema, explicit())
    } else {
        Vec::new()
    };
    let selected_index = if suggestions.is_empty() {
        0
    } else {
        selected().min(suggestions.len().saturating_sub(1))
    };
    let popup_style = {
        let safe_cursor = cursor().min(sql.len());
        let before = &sql[..safe_cursor];
        let row = before.matches('\n').count();
        let col = before.rsplit('\n').next().unwrap_or("").chars().count();
        let top = 12 + (row as f64 * 20.625) as i32;
        let left = 48 + (col as f64 * 7.5) as i32;
        format!("top: {top}px; left: {left}px;")
    };
    let editor_class = if state.sql_editor_theme == "dark" {
        "sql-editor sql-editor-input sql-editor-input-dark"
    } else {
        "sql-editor sql-editor-input sql-editor-input-light"
    };
    let highlight_class = if state.sql_editor_theme == "dark" {
        "sql-editor-highlight sql-editor-highlight-dark"
    } else {
        "sql-editor-highlight sql-editor-highlight-light"
    };
    let highlighted = sql_lsp::highlight_sql_html(&sql);
    let line_total = sql.matches('\n').count() + 1;

    use_effect(move || {
        let _ = studio.read().sql_input.len();
        sync_editor_scroll();
    });

    rsx! {
        div { class: "sql-editor-wrap",
            div { class: "sql-editor-gutter", id: "sql-editor-gutter", "aria-hidden": "true",
                for line_number in 1..=line_total {
                    span { class: "sql-editor-line-no mono", "{line_number}" }
                }
            }
            pre { class: "{highlight_class}", id: "sql-editor-highlight", "aria-hidden": "true",
                dangerous_inner_html: "{highlighted}"
            }
            textarea {
                id: "sql-editor-input",
                class: "{editor_class}",
                spellcheck: "false",
                value: "{sql}",
                placeholder: "Write SQL and press Ctrl+Enter to run through the gateway...",
                oninput: move |event| {
                    let value = event.value();
                    set_active_sql(studio, value.clone());
                    let position = textarea_cursor(&value);
                    cursor.set(position);
                    let before = &value[..position.min(value.len())];
                    let word_len = before
                        .chars()
                        .rev()
                        .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '$')
                        .count();
                    let dot_trigger = before.trim_end().ends_with('.');
                    if dot_trigger || word_len >= 2 {
                        explicit.set(false);
                        selected.set(0);
                        open.set(true);
                    } else {
                        open.set(false);
                    }
                },
                onscroll: move |_| sync_editor_scroll(),
                onkeydown: move |event| {
                    let key = event.key();
                    let mods = event.modifiers();
                    let ctrl_or_meta = mods.ctrl() || mods.meta();
                    let ctrl_space = ctrl_or_meta
                        && matches!(key, Key::Character(ref ch) if ch == " ");
                    let format_shortcut = ctrl_or_meta
                        && mods.shift()
                        && matches!(key, Key::Character(ref ch) if ch.eq_ignore_ascii_case("f"));

                    if key == Key::Enter && ctrl_or_meta {
                        event.prevent_default();
                        open.set(false);
                        on_execute.call(());
                        return;
                    }
                    if format_shortcut {
                        event.prevent_default();
                        let formatted = sql_lsp::format_sql(&studio.read().sql_input);
                        set_active_sql(studio, formatted.clone());
                        cursor.set(formatted.len());
                        studio.write().sql_toast = "Formatted SQL".to_string();
                        open.set(false);
                        return;
                    }
                    if ctrl_or_meta
                        && matches!(key, Key::Character(ref ch) if ch.eq_ignore_ascii_case("s"))
                    {
                        event.prevent_default();
                        on_save.call(());
                        return;
                    }
                    if ctrl_space {
                        event.prevent_default();
                        let current = studio.read().sql_input.clone();
                        let position = textarea_cursor(&current);
                        cursor.set(position);
                        let items = sql_lsp::completions(&current, position, &schema, true);
                        explicit.set(true);
                        selected.set(0);
                        if items.is_empty() {
                            studio.write().sql_toast = "No schema completions at this position".to_string();
                            open.set(false);
                        } else {
                            open.set(true);
                        }
                        return;
                    }

                    if open() && !suggestions.is_empty() {
                        match key {
                            Key::ArrowDown => {
                                event.prevent_default();
                                selected.set((selected_index + 1) % suggestions.len());
                            }
                            Key::ArrowUp => {
                                event.prevent_default();
                                selected.set(
                                    (selected_index + suggestions.len() - 1) % suggestions.len(),
                                );
                            }
                            Key::Enter | Key::Tab => {
                                event.prevent_default();
                                let item = suggestions[selected_index].clone();
                                apply_completion(
                                    studio,
                                    open,
                                    pending_cursor,
                                    cursor,
                                    &item,
                                );
                            }
                            Key::Escape => {
                                event.prevent_default();
                                open.set(false);
                            }
                            _ => {}
                        }
                        return;
                    }

                    if key == Key::Tab {
                        event.prevent_default();
                        let current = studio.read().sql_input.clone();
                        let position = textarea_cursor(&current);
                        let safe = position.min(current.len());
                        let mut next = String::with_capacity(current.len() + 2);
                        next.push_str(&current[..safe]);
                        next.push_str("  ");
                        next.push_str(&current[safe..]);
                        set_active_sql(studio, next.clone());
                        let next_position = safe + 2;
                        cursor.set(next_position);
                        pending_cursor.set(Some(byte_to_utf16(&next, next_position)));
                    }
                },
                onclick: move |_| {
                    let current = studio.read().sql_input.clone();
                    cursor.set(textarea_cursor(&current));
                },
                onkeyup: move |event| {
                    let current = studio.read().sql_input.clone();
                    cursor.set(textarea_cursor(&current));
                    if matches!(event.key(), Key::ArrowLeft | Key::ArrowRight | Key::ArrowUp | Key::ArrowDown | Key::Home | Key::End) && open() {
                        selected.set(0);
                    }
                },
            }

            if open() && !suggestions.is_empty() {
                div { class: "sql-lsp-popup", style: "{popup_style}",
                    div { class: "sql-lsp-head",
                        {icon_markup("terminal")}
                        span { "SQL LSP" }
                        span { class: "mono", "{suggestions.len()} suggestion(s)" }
                    }
                    div { class: "sql-lsp-list", role: "listbox",
                        for (item_index, item) in suggestions.iter().enumerate() {
                            {
                                let is_selected = item_index == selected_index;
                                let item_class = if is_selected {
                                    "sql-lsp-item sql-lsp-item-active"
                                } else {
                                    "sql-lsp-item"
                                };
                                let item_click = item.clone();
                                rsx! {
                                    button {
                                        r#type: "button",
                                        class: "{item_class}",
                                        role: "option",
                                        "aria-selected": if is_selected { "true" } else { "false" },
                                        onmousedown: move |event| event.prevent_default(),
                                        onclick: move |_| {
                                            apply_completion(
                                                studio,
                                                open,
                                                pending_cursor,
                                                cursor,
                                                &item_click,
                                            );
                                        },
                                        span { class: "sql-lsp-kind", "{item.kind}" }
                                        span { class: "sql-lsp-name mono", "{item.label}" }
                                        span { class: "sql-lsp-detail", "{item.detail}" }
                                    }
                                }
                            }
                        }
                    }
                    div { class: "sql-lsp-foot mono",
                        "Ctrl+Space trigger · ↑↓ navigate · Enter/Tab insert · Esc close"
                    }
                }
            }
        }
    }
}
